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
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func runDockerTestProxy() int {
	sockPath := os.Getenv("OAP_TEST_SOCK_PATH")
	upstreamURL := os.Getenv("OAP_TEST_UPSTREAM_URL")
	realKey := os.Getenv("OAP_TEST_REAL_KEY")

	prov, err := proxy.NewOpenAIProvider(proxy.BuiltinConfig{BaseURL: upstreamURL, APIKey: realKey})
	if err != nil {
		return 2
	}
	reg := proxy.NewRegistry()
	_ = reg.Register(prov)
	srv, err := proxy.NewServer(proxy.ServerConfig{SocketPath: sockPath, Registry: reg})
	if err != nil {
		return 3
	}
	wait, err := srv.ListenAndServeInBackground()
	if err != nil {
		return 4
	}
	_, _ = fmt.Fprintln(os.Stdout, "PROXY_READY")

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	<-sigCtx.Done()
	_ = srv.Shutdown(context.Background())
	_ = wait()
	return 0
}

func startHostProxyForDockerTest(t *testing.T, upstreamURL, realKey string) string {
	t.Helper()
	sockDir, err := os.MkdirTemp("/tmp", "oapdk-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sockDir, 0o700); err != nil { //nolint:gosec // private owner-only 0o700 socket directory (2026-12-10)
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "proxy.sock")

	exePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	var cmd *exec.Cmd
	if proxy.InspectSELinux().Enforcing {
		// Launch proxy listener in spc_t so SELinux-confined container_t can connect via UDS.
		cmd = exec.CommandContext(context.Background(), "runcon", "-t", "spc_t", "/bin/sh", "-c", `exec "$1"`, "_", exePath) //nolint:gosec // SELinux spc_t test proxy (2026-12-09)
	} else {
		cmd = exec.CommandContext(context.Background(), exePath) //nolint:gosec // test helper proxy (2026-12-09)
	}
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"OAP_TEST_DOCKER_PROXY=1",
		"OAP_TEST_SOCK_PATH=" + sockPath,
		"OAP_TEST_UPSTREAM_URL=" + upstreamURL,
		"OAP_TEST_REAL_KEY=" + realKey,
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start host proxy failed: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
		_ = cmd.Wait()
	})

	readyBuf := make([]byte, 64)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if info, err := os.Lstat(sockPath); err == nil && info.Mode()&os.ModeSocket != 0 {
			_ = stdout
			_ = readyBuf
			return sockPath
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for Docker test proxy socket (stderr=%s)", stderr.String())
	return ""
}

func TestDockerRunnerTwoPhaseOfflineAndDiffVerification(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real docker container test in -short mode")
	}
	if err := exec.CommandContext(context.Background(), "docker", "info").Run(); err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("docker daemon unavailable in CI: %v", err)
		}
		t.Skipf("docker daemon unavailable, skipping real container test: %v", err)
	}
	if err := exec.CommandContext(context.Background(), "docker", "image", "inspect", "alpine:latest").Run(); err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("alpine:latest image missing in CI: %v", err)
		}
		t.Skipf("alpine:latest image not cached locally, skipping offline container test: %v", err)
	}

	realKey := synthSecret(t, "sk-proj-", 28)
	var seenAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"docker-proxy-ok"}`))
	}))
	defer upstream.Close()

	sockPath := startHostProxyForDockerTest(t, upstream.URL, realKey)

	// Build static CGO_ENABLED=0 binary for /opt/oap/oap mount inside alpine container.
	shimBin := filepath.Join(t.TempDir(), "oap")
	buildCmd := exec.CommandContext(context.Background(), "go", "build", "-trimpath", "-o", shimBin, "../../cmd/oap") //nolint:gosec // build static shim binary for real docker container test (2026-12-09)
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("failed building static oap shim: %v\n%s", err, string(out))
	}

	repoDir := initTestGitRepo(t, map[string]string{
		"app.txt":     "initial\n",
		"v2/doc.txt":  "v2\n",
		"obsolete.md": "remove me\n",
	})
	if err := os.Symlink("v2", filepath.Join(repoDir, "latest")); err != nil {
		t.Fatal(err)
	}
	for _, gargs := range [][]string{
		{"add", "latest"},
		{"commit", "-q", "-m", "add internal symlink"},
	} {
		gcmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", repoDir, "-c", "user.name=Test", "-c", "user.email=test@example.com"}, gargs...)...) //nolint:gosec // test git repo commit (2026-12-10)
		if gout, gerr := gcmd.CombinedOutput(); gerr != nil {
			t.Fatalf("git %v failed: %v\n%s", gargs, gerr, string(gout))
		}
	}
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}

	runner := &sandbox.DockerRunner{DefaultImage: "alpine:latest"}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// Exercise Phase 1 setup commit (writes marker file inside image /tmp/prep-marker, deletes obsolete.md while repo has internal symlink) + Phase 2 offline run.
	env, err := runner.Prepare(ctx, sandbox.SandboxSpec{
		RunID:           "dk1",
		RepoDir:         repoDir,
		ProxySocketPath: sockPath,
		ShimBinaryPath:  shimBin,
		Canary:          canary,
		RepoConfig: domain.RepoConfig{
			Image: "alpine:latest",
			Setup: []string{
				"echo prepared > /tmp/prep-marker",
				"echo ws-dep > /workspace/prep-dep.txt",
				"rm -f /workspace/obsolete.md",
			},
		},
	})
	if err != nil {
		t.Fatalf("DockerRunner.Prepare failed: %v", err)
	}
	inst, err := runner.Start(ctx, env)
	if err != nil {
		t.Fatalf("DockerRunner.Start failed: %v", err)
	}
	defer func() { _ = runner.Destroy(context.Background(), inst) }()

	// Verify inside container:
	// 1) Phase 1 setup file exists in container (/tmp/prep-marker) and obsolete.md stayed deleted while symlink latest -> v2 intact
	// 2) Only lo interface exists (network_mode: none)
	// 3) Real host key is absent from env
	// 4) Host UDS proxy works via $OPENAI_BASE_URL & $OPENAI_API_KEY
	agentScript := `set -e
grep -q '^prepared$' /tmp/prep-marker
grep -q '^ws-dep$' /workspace/prep-dep.txt
grep -q '^v2$' /workspace/latest/doc.txt
if [ -e /workspace/obsolete.md ]; then
  echo "OBSOLETE_REAPPEARED" >&2
  exit 8
fi
if touch /run/oap-proxy/should-fail 2>/dev/null || rm -f /run/oap-proxy/proxy.sock 2>/dev/null; then
  echo "SOCK_DIR_WRITABLE" >&2
  exit 9
fi
if ls /sys/class/net | grep -vx lo; then
  echo "UNEXPECTED_NET_IFACE" >&2
  exit 10
fi
if [ "$OPENAI_API_KEY" != "oap-placeholder-token" ]; then
  echo "WRONG_PLACEHOLDER" >&2
  exit 11
fi
wget -qO- --header="Authorization: Bearer $OPENAI_API_KEY" "$OPENAI_BASE_URL/models" > result.json
echo "updated" >> app.txt
`
	var stdout, stderr bytes.Buffer
	code, err := runner.Exec(ctx, inst, sandbox.ExecRequest{
		Argv:   []string{"sh", "-c", agentScript},
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil || code != 0 {
		t.Fatalf("DockerRunner.Exec failed: code=%d err=%v stderr=%s stdout=%s", code, err, stderr.String(), stdout.String())
	}
	if seenAuth != "Bearer "+realKey {
		t.Fatalf("expected host proxy to inject real key upstream, got %q", seenAuth)
	}

	patch, err := runner.ExtractDiff(ctx, inst)
	if err != nil {
		t.Fatalf("DockerRunner.ExtractDiff failed: %v", err)
	}
	patchStr := string(patch)
	if !strings.Contains(patchStr, `"status":"docker-proxy-ok"`) || !strings.Contains(patchStr, "+updated") {
		t.Fatalf("unexpected Docker extracted diff:\n%s", patchStr)
	}
	if strings.Contains(patchStr, realKey) {
		t.Fatal("real key leaked in Docker diff")
	}

	// Verify symlink escape created inside container fails closed during host ExtractDiff.
	badCode, err := runner.Exec(ctx, inst, sandbox.ExecRequest{
		Argv: []string{"sh", "-c", "ln -s /etc/passwd /workspace/evil-link"},
	})
	if err != nil || badCode != 0 {
		t.Fatalf("creating symlink in container failed: code=%d err=%v", badCode, err)
	}
	if _, err := runner.ExtractDiff(ctx, inst); !errors.Is(err, security.ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape for container symlink escape, got %v", err)
	}

	// Remove symlink and verify honey-token canary leak inside container fails closed.
	rmCode, err := runner.Exec(ctx, inst, sandbox.ExecRequest{
		Argv: []string{"sh", "-c", "rm -f /workspace/evil-link"},
	})
	if err != nil || rmCode != 0 {
		t.Fatalf("cleaning symlink in container failed: code=%d err=%v", rmCode, err)
	}
	half := len(canary.Token()) / 2
	canaryCmd := fmt.Sprintf("printf '%%s%%s\\n' %q %q > /workspace/canary.txt", canary.Token()[:half], canary.Token()[half:])
	cCode, err := runner.Exec(ctx, inst, sandbox.ExecRequest{
		Argv: []string{"sh", "-c", canaryCmd},
	})
	if err != nil || cCode != 0 {
		t.Fatalf("writing canary file failed: code=%d err=%v", cCode, err)
	}
	if _, err := runner.ExtractDiff(ctx, inst); !errors.Is(err, security.ErrCanaryLeak) {
		t.Fatalf("expected ErrCanaryLeak for container canary leak, got %v", err)
	}
}
