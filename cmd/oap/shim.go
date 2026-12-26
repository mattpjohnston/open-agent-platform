package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

type shimOptions struct {
	sockPath         string
	listenAddr       string
	placeholderToken string
	shutdownTimeout  time.Duration
	execAgent        bool
	workDir          string
	maxCmdTimeout    int
	spillDir         string
	mcpSockPath      string
}

type shimReadyInfo struct {
	Listen  string `json:"listen,omitempty"`
	Socket  string `json:"socket"`
	WorkDir string `json:"workdir,omitempty"`
	Mode    string `json:"mode,omitempty"`
}

func newShimCmd(rootOpts *rootOptions) *cobra.Command {
	var opts shimOptions
	cmd := &cobra.Command{
		Use:   "shim [flags] -- <command...>",
		Short: "Bridge container loopback HTTP/SSE requests or run oap-execd over host UDS",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runShimCmd(cmd, rootOpts, opts, args)
		},
	}

	defaultSock := defaultProxySocketPath()
	cmd.Flags().SetInterspersed(false)
	cmd.Flags().StringVar(&opts.sockPath, "sock", defaultSock, "mounted host Unix domain socket path")
	cmd.Flags().StringVar(&opts.listenAddr, "listen", "127.0.0.1:18080", "loopback listen host:port")
	cmd.Flags().StringVar(&opts.placeholderToken, "placeholder-token", proxy.DefaultPlaceholderToken, "placeholder token injected into child env")
	cmd.Flags().DurationVar(&opts.shutdownTimeout, "shutdown-timeout", 5*time.Second, "graceful shutdown timeout")
	cmd.Flags().BoolVar(&opts.execAgent, "exec-agent", false, "run zero-dep sandbox-hands oap-execd JSON-RPC executor over --sock")
	cmd.Flags().StringVar(&opts.workDir, "workdir", ".", "confined workspace directory for --exec-agent")
	cmd.Flags().IntVar(&opts.maxCmdTimeout, "max-cmd-timeout", proxy.DefaultExecMaxCmdTimeoutSeconds, "maximum policy-capped bash timeout_s for --exec-agent")
	cmd.Flags().StringVar(&opts.spillDir, "spill-dir", proxy.DefaultExecSpillDir, "spillover directory for >32 KiB bash output in --exec-agent")
	cmd.Flags().StringVar(&opts.mcpSockPath, "mcp-sock", "", "optional host MCP broker UDS path exposed via oap-mcp inside --exec-agent")

	cmd.AddCommand(newShimMCPCmd(), newShimLSPCmd())
	return cmd
}

func runShimCmd(cmd *cobra.Command, rootOpts *rootOptions, opts shimOptions, args []string) error {
	if opts.execAgent {
		if len(args) > 0 {
			return security.InvalidInputError("shim --exec-agent does not accept positional command arguments")
		}
		var readyErr error
		agentCfg := proxy.ExecAgentConfig{
			SocketPath:           opts.sockPath,
			WorkDir:              opts.workDir,
			MaxCmdTimeoutSeconds: opts.maxCmdTimeout,
			SpillDir:             opts.spillDir,
			MCPSockPath:          opts.mcpSockPath,
			PlaceholderToken:     opts.placeholderToken,
			OnReady: func(boundSock string) {
				if rootOpts.jsonOutput {
					readyErr = writeJSON(cmd.ErrOrStderr(), shimReadyInfo{
						Socket:  boundSock,
						WorkDir: opts.workDir,
						Mode:    "exec-agent",
					})
				}
			},
		}
		var err error
		if strings.EqualFold(strings.TrimSpace(opts.sockPath), "stdio") {
			err = proxy.RunExecAgentOnStream(cmd.Context(), agentCfg, cmd.InOrStdin(), cmd.OutOrStdout())
		} else {
			err = proxy.RunExecAgent(cmd.Context(), agentCfg)
		}
		if readyErr != nil {
			return readyErr
		}
		return err
	}

	if len(args) == 0 {
		return security.InvalidInputError("shim requires a child command to execute")
	}

	var readyErr error
	exitCode, err := proxy.RunShim(cmd.Context(), proxy.ShimConfig{
		SocketPath:       opts.sockPath,
		ListenAddr:       opts.listenAddr,
		PlaceholderToken: opts.placeholderToken,
		Command:          args,
		Stdin:            cmd.InOrStdin(),
		Stdout:           cmd.OutOrStdout(),
		Stderr:           cmd.ErrOrStderr(),
		ShutdownTimeout:  opts.shutdownTimeout,
		OnReady: func(boundAddr string) {
			if rootOpts.jsonOutput {
				readyErr = writeJSON(cmd.ErrOrStderr(), shimReadyInfo{
					Listen: boundAddr,
					Socket: opts.sockPath,
				})
			}
		},
	})
	if readyErr != nil {
		return readyErr
	}
	if err != nil {
		return err
	}
	if exitCode != 0 {
		return exitError{code: exitCode}
	}
	return nil
}

type shimMCPOptions struct {
	sockPath         string
	mcpURL           string
	placeholderToken string
	timeout          time.Duration
}

func resolveShimMCPConfig(opts shimMCPOptions) proxy.MCPClientConfig {
	sock := strings.TrimSpace(opts.sockPath)
	if sock == "" {
		sock = strings.TrimSpace(os.Getenv("OAP_MCP_SOCK"))
	}
	baseURL := strings.TrimSpace(opts.mcpURL)
	if baseURL == "" {
		baseURL = strings.TrimSpace(os.Getenv("OAP_MCP_BASE_URL"))
	}
	tok := strings.TrimSpace(opts.placeholderToken)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("OAP_PROXY_TOKEN"))
	}
	return proxy.MCPClientConfig{
		SocketPath:       sock,
		BaseURL:          baseURL,
		PlaceholderToken: tok,
		Timeout:          opts.timeout,
	}
}

func newShimMCPCmd() *cobra.Command {
	var opts shimMCPOptions
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Deferred zero-prefix-bloat MCP discovery and invocation bridge (oap-mcp)",
	}
	cmd.PersistentFlags().StringVar(&opts.sockPath, "sock", "", "host MCP broker UDS path (defaults to OAP_MCP_SOCK)")
	cmd.PersistentFlags().StringVar(&opts.mcpURL, "mcp-url", "", "loopback MCP shim base URL (defaults to OAP_MCP_BASE_URL)")
	cmd.PersistentFlags().StringVar(&opts.placeholderToken, "placeholder-token", "", "placeholder token (defaults to OAP_PROXY_TOKEN)")
	cmd.PersistentFlags().DurationVar(&opts.timeout, "timeout", 0, "optional MCP broker client timeout (0 uses host-safe 5m default covering approval waits)")

	searchCmd := &cobra.Command{
		Use:   "search [query]",
		Short: "Search allowlisted host MCP tools on demand",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			query := ""
			if len(args) == 1 {
				query = args[0]
			}
			tools, err := proxy.MCPSearch(cmd.Context(), resolveShimMCPConfig(opts), query)
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), map[string]any{"tools": tools})
		},
	}

	callCmd := &cobra.Command{
		Use:   "call <server> <tool> [json-args]",
		Short: "Invoke an allowlisted host MCP tool via UDS",
		Args:  cobra.RangeArgs(2, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			rawArgs := []byte("{}")
			if len(args) == 3 {
				rawArgs = []byte(args[2])
			}
			resp, err := proxy.MCPCall(cmd.Context(), resolveShimMCPConfig(opts), args[0], args[1], rawArgs)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), string(resp))
			return err
		},
	}

	var batchMaxConc int
	batchCmd := &cobra.Command{
		Use:   "batch [json-calls]",
		Short: "Execute a bounded concurrent batch of MCP tool calls via the host MCP proxy (host-enforced per-tool policy)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var rawInput []byte
			var err error
			if len(args) == 1 {
				rawInput = []byte(args[0])
			} else {
				rawInput, err = io.ReadAll(io.LimitReader(cmd.InOrStdin(), 1<<20))
				if err != nil {
					return security.InvalidInputError("cannot read mcp batch input")
				}
			}
			var calls []proxy.MCPBatchCall
			if err := json.Unmarshal(rawInput, &calls); err != nil {
				var wrapped struct {
					Calls []proxy.MCPBatchCall `json:"calls"`
				}
				if werr := json.Unmarshal(rawInput, &wrapped); werr != nil {
					return security.InvalidInputError("mcp batch expects a JSON array of calls or {\"calls\":[...]}")
				}
				calls = wrapped.Calls
			}
			res, err := proxy.MCPBatchBridge(cmd.Context(), resolveShimMCPConfig(opts), calls, batchMaxConc)
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), res)
		},
	}
	batchCmd.Flags().IntVar(&batchMaxConc, "max-concurrent", 4, "maximum concurrent MCP batch calls (1..16)")

	cmd.AddCommand(searchCmd, callCmd, batchCmd)
	return cmd
}

func newShimLSPCmd() *cobra.Command {
	var (
		binary   string
		language string
		exts     []string
		workDir  string
		timeout  time.Duration
	)
	cmd := &cobra.Command{
		Use:   "lsp [files...]",
		Short: "Run deferred post-edit JSON-RPC LSP diagnostics against a host-configured language server (oap-lsp)",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var servers []proxy.LSPServerConfig
			if strings.TrimSpace(binary) != "" {
				servers = append(servers, proxy.LSPServerConfig{
					Language:   language,
					Binary:     strings.TrimSpace(binary),
					Extensions: exts,
					Timeout:    timeout,
				})
			}
			rep, err := proxy.RunLSPDiagnostics(cmd.Context(), servers, workDir, args, security.NewSecretBackstop(), nil)
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), rep)
		},
	}
	cmd.Flags().StringVar(&binary, "binary", "", "host language server binary")
	cmd.Flags().StringVar(&language, "language", "", "LSP languageId")
	cmd.Flags().StringSliceVar(&exts, "ext", nil, "file extensions handled by the LSP server")
	cmd.Flags().StringVar(&workDir, "workdir", ".", "workspace directory")
	cmd.Flags().DurationVar(&timeout, "timeout", 8*time.Second, "LSP diagnostics timeout")
	return cmd
}
