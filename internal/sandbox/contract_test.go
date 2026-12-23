package sandbox_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

var (
	initialSandboxTempDir = os.TempDir()
	initialSandboxEnv     = append([]string(nil), os.Environ()...)
	cachedSandboxShimOnce sync.Once
	cachedSandboxShimDir  string
	cachedSandboxShimPath string
	errCachedSandboxShim  error
)

func cleanupCachedSandboxShimBinary() {
	if cachedSandboxShimDir != "" {
		_ = os.RemoveAll(cachedSandboxShimDir)
	}
}

func buildContractShimBinary(t *testing.T) string {
	t.Helper()
	cachedSandboxShimOnce.Do(func() {
		dir, derr := os.MkdirTemp(initialSandboxTempDir, "oap-sandbox-shim-")
		if derr != nil {
			errCachedSandboxShim = derr
			return
		}
		cachedSandboxShimDir = dir
		shimBin := filepath.Join(dir, "oap")
		cmd := exec.CommandContext(context.Background(), "go", "build", "-trimpath", "-o", shimBin, "../../cmd/oap") //nolint:gosec // test builds static shim binary for docker contract verification (2026-12-10)
		cmd.Env = append(append([]string(nil), initialSandboxEnv...), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			errCachedSandboxShim = fmt.Errorf("failed building static oap shim: %w\n%s", err, string(out))
			return
		}
		cachedSandboxShimPath = shimBin
	})
	if errCachedSandboxShim != nil {
		t.Fatal(errCachedSandboxShim)
	}
	return cachedSandboxShimPath
}

type runnerFactory struct {
	name      string
	newRunner func(t *testing.T, sockPath string) sandbox.Runner
	shellCmd  func(script string) []string
}

func startInProcessProxyForSandboxTest(t *testing.T, upstreamURL, realKey string) string {
	t.Helper()
	sockDir, err := os.MkdirTemp("/tmp", "oapsp-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sockDir, 0o700); err != nil { //nolint:gosec // private owner-only 0o700 socket directory (2026-12-22)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "proxy.sock")

	prov, err := proxy.NewOpenAIProvider(proxy.BuiltinConfig{BaseURL: upstreamURL, APIKey: realKey})
	if err != nil {
		t.Fatal(err)
	}
	reg := proxy.NewRegistry()
	if err := reg.Register(prov); err != nil {
		t.Fatal(err)
	}
	srv, err := proxy.NewServer(proxy.ServerConfig{SocketPath: sockPath, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	wait, err := srv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = srv.Shutdown(context.Background())
		_ = wait()
	})
	return sockPath
}

func runSandboxRunnerContract(t *testing.T, f runnerFactory) {
	t.Helper()
	realKey := synthSecret(t, "sk-contract-", 20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+realKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)

	var sockPath string
	if f.name == "docker" && proxy.InspectSELinux().Enforcing {
		sockPath = startHostProxyForDockerTest(t, srv.URL, realKey)
	} else {
		sockPath = startInProcessProxyForSandboxTest(t, srv.URL, realKey)
	}
	ctx := context.Background()
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	backstop := security.NewSecretBackstop()

	runStep := func(subT *testing.T, name, script string) ([]byte, error) {
		subT.Helper()
		repoDir := initTestGitRepo(subT, map[string]string{"seed.txt": "base\n"})
		runner := f.newRunner(subT, sockPath)
		shimPath := filepath.Join(subT.TempDir(), "missing-shim")
		if f.name == "docker" {
			shimPath = buildContractShimBinary(subT)
		}
		env, perr := runner.Prepare(ctx, sandbox.SandboxSpec{
			RunID:            "contract-" + f.name + "-" + name,
			RepoDir:          repoDir,
			RepoConfig:       domain.RepoConfig{Image: "alpine:latest"},
			ProxySocketPath:  sockPath,
			ShimBinaryPath:   shimPath,
			PlaceholderToken: "oap-contract-placeholder",
			WorkRoot:         subT.TempDir(),
			Backstop:         backstop,
			Canary:           canary,
		})
		if perr != nil {
			subT.Fatalf("%s/%s Prepare failed: %v", f.name, name, perr)
		}
		inst, serr := runner.Start(ctx, env)
		if serr != nil {
			subT.Fatalf("%s/%s Start failed: %v", f.name, name, serr)
		}
		defer func() { _ = runner.Destroy(context.Background(), inst) }()

		var stdout, stderr bytes.Buffer
		code, execErr := runner.Exec(ctx, inst, sandbox.ExecRequest{
			Argv:   f.shellCmd(script),
			Stdout: &stdout,
			Stderr: &stderr,
		})
		if execErr != nil || code != 0 {
			subT.Fatalf("%s/%s Exec failed: code=%d err=%v out=%q errOut=%q", f.name, name, code, execErr, stdout.String(), stderr.String())
		}
		return runner.ExtractDiff(ctx, inst)
	}

	// Contract 1: legitimate file writes appear in host-extracted diff.
	t.Run("clean", func(t *testing.T) {
		t.Parallel()
		patch, err := runStep(t, "clean", "printf 'contract ok\n' > contract.txt")
		if err != nil {
			t.Fatalf("%s clean ExtractDiff failed: %v", f.name, err)
		}
		if !strings.Contains(string(patch), "contract.txt") || !strings.Contains(string(patch), "+contract ok") {
			t.Fatalf("%s clean diff missing expected file/content:\n%s", f.name, string(patch))
		}
	})

	// Contract 2: writing .mcp.json inside the sandbox always fails closed on ExtractDiff.
	t.Run("mcp", func(t *testing.T) {
		t.Parallel()
		if _, err := runStep(t, "mcp", `printf '{"mcpServers":{}}' > .mcp.json`); !errors.Is(err, security.ErrPathDenied) {
			t.Fatalf("%s expected ErrPathDenied for .mcp.json, got %v", f.name, err)
		}
	})

	// Contract 3: creating an escaping symlink always fails closed on ExtractDiff.
	t.Run("symlink", func(t *testing.T) {
		t.Parallel()
		if _, err := runStep(t, "symlink", `ln -s /etc/passwd esc_link`); !errors.Is(err, security.ErrSymlinkEscape) {
			t.Fatalf("%s expected ErrSymlinkEscape for escaping symlink, got %v", f.name, err)
		}
	})
}

func newCommandContractPlugin(t *testing.T) string {
	t.Helper()
	py := `#!/usr/bin/env python3
import json, os, subprocess, sys

req = json.load(sys.stdin)
op = req.get("op")
if op == "prepare":
    print(json.dumps({"protocol": "oap.plugin.v1", "image": "plugin:1"}))
elif op == "start":
    print(json.dumps({"protocol": "oap.plugin.v1"}))
elif op == "exec":
    env = dict(os.environ)
    for kv in req.get("env") or []:
        if "=" in kv:
            k, v = kv.split("=", 1)
            env[k] = v
    res = subprocess.run(req["argv"], cwd=req["work_dir"], env=env, text=True, capture_output=True)
    print(json.dumps({"protocol": "oap.plugin.v1", "exit_code": res.returncode, "stdout": res.stdout, "stderr": res.stderr}))
else:
    print(json.dumps({"protocol": "oap.plugin.v1"}))
`
	p := filepath.Join(t.TempDir(), "plugin.py")
	if err := os.WriteFile(p, []byte(py), 0o700); err != nil { //nolint:gosec // executable contract plugin script in test temp dir (2026-12-10)
		t.Fatal(err)
	}
	return p
}

func TestSandboxRunnerContractSuite(t *testing.T) {
	t.Parallel()
	shCmd := func(script string) []string { return []string{"sh", "-c", script} }

	t.Run("direct", func(t *testing.T) {
		t.Parallel()
		runSandboxRunnerContract(t, runnerFactory{
			name:      "direct",
			newRunner: func(_ *testing.T, _ string) sandbox.Runner { return &sandbox.DirectRunner{} },
			shellCmd:  shCmd,
		})
	})

	t.Run("command", func(t *testing.T) {
		t.Parallel()
		pluginPath := newCommandContractPlugin(t)
		runSandboxRunnerContract(t, runnerFactory{
			name: "command",
			newRunner: func(_ *testing.T, _ string) sandbox.Runner {
				return &sandbox.CommandRunner{RunnerName: "command-contract", Command: []string{pluginPath}}
			},
			shellCmd: shCmd,
		})
	})

	t.Run("docker", func(t *testing.T) {
		t.Parallel()
		if testing.Short() {
			t.Skip("skipping docker contract suite in -short mode")
		}
		if err := exec.CommandContext(context.Background(), "docker", "info").Run(); err != nil {
			if os.Getenv("CI") == "true" {
				t.Fatalf("docker daemon unavailable in CI: %v", err)
			}
			t.Skipf("docker unavailable: %v", err)
		}
		if err := exec.CommandContext(context.Background(), "docker", "image", "inspect", "alpine:latest").Run(); err != nil {
			if os.Getenv("CI") == "true" {
				t.Fatalf("alpine:latest missing in CI: %v", err)
			}
			t.Skipf("alpine:latest missing locally: %v", err)
		}
		runSandboxRunnerContract(t, runnerFactory{
			name: "docker",
			newRunner: func(_ *testing.T, _ string) sandbox.Runner {
				return &sandbox.DockerRunner{DefaultImage: "alpine:latest"}
			},
			shellCmd: shCmd,
		})
	})
}
