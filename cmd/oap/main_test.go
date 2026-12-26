package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
)

var (
	sigChildOnce  sync.Once
	sigChildDir   string
	sigChildPath  string
	errSigChild   error
	dockerTestSem = make(chan struct{}, 4)
)

func acquireDockerSlot(t *testing.T) {
	t.Helper()
	dockerTestSem <- struct{}{}
	t.Cleanup(func() { <-dockerTestSem })
}

func acquireDockerSlotFn() func() {
	dockerTestSem <- struct{}{}
	return func() { <-dockerTestSem }
}

// initStaticTestTokenEnvs seeds per-test synthetic token env vars once before m.Run()
// so parallel CLI E2E tests can authenticate via --token-env without mutating process env
// concurrently (avoiding t.Setenv serialization while remaining 100% race-free).
var staticTestTokenSpecs = []struct {
	envName string
	prefix  string
	bytes   int
}{
	{"OAP_M9_LARGE_PUBS_TOKEN", "oapop_", 16},
	{"OAP_DOCKER_HOST_SECRET", "ghp_", 16},
	{"OAP_M4_MCP_TOKEN", "sk", 16},
	{"OAP_M4_GH_SECRET", "wh_", 16},
	{"OAP_M4_CTRL_TOKEN", "oapop_", 16},
	{"OAP_M4_WORKER_TOKEN", "oapw_", 16},
	{"OAP_CLI_TEST_TOKEN", "github_pat_", 16},
	{"OAP_LIVE_CTRL_TOKEN", "oapop_", 16},
	{"OAP_LIVE_WRK_TOKEN", "oapwrk_", 16},
	{"M9_OP_TOKEN", "oapop_", 16},
	{"M9_GH_TOKEN", "oapgh_", 16},
}

func initStaticTestTokenEnvs() func() {
	type prevVal struct {
		val string
		ok  bool
	}
	prev := make(map[string]prevVal, len(staticTestTokenSpecs))
	for _, spec := range staticTestTokenSpecs {
		v, ok := os.LookupEnv(spec.envName)
		prev[spec.envName] = prevVal{val: v, ok: ok}
		buf := make([]byte, spec.bytes)
		if _, err := rand.Read(buf); err != nil {
			panic("generate static test token: " + err.Error())
		}
		if err := os.Setenv(spec.envName, spec.prefix+hex.EncodeToString(buf)); err != nil {
			panic("set static test token env: " + err.Error())
		}
	}
	initialTestEnv = append([]string(nil), os.Environ()...)
	return func() {
		for envName, p := range prev {
			if p.ok {
				_ = os.Setenv(envName, p.val)
			} else {
				_ = os.Unsetenv(envName)
			}
		}
	}
}

func requireStaticTestToken(t *testing.T, envName string) string {
	t.Helper()
	v := os.Getenv(envName)
	if v == "" {
		t.Fatalf("expected TestMain to pre-seed %s", envName)
	}
	return v
}

func TestMain(m *testing.M) {
	if os.Getenv("OAP_TEST_RUN_CMD") == "1" {
		os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
	}
	restoreEnvs := initStaticTestTokenEnvs()
	paceStubDir := shadowInstalledPace()
	code := m.Run()
	_ = os.RemoveAll(paceStubDir)
	restoreEnvs()
	cleanupCachedTestOAPBinary()
	if sigChildDir != "" {
		_ = os.RemoveAll(sigChildDir)
	}
	os.Exit(code)
}

// shadowInstalledPace puts a failing `pace` first on PATH. Commands without --pace-bin would
// otherwise run the developer's real one, and routing would depend on their live allowance.
func shadowInstalledPace() string {
	dir, err := os.MkdirTemp("", "oap-pace-stub-")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pace"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		panic(err)
	}
	if err := os.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH")); err != nil {
		panic(err)
	}
	return dir
}

func buildSigChildBinary(t *testing.T) string {
	t.Helper()
	sigChildOnce.Do(func() {
		dir, err := os.MkdirTemp(initialTestTempDir, "oap-sigchild-")
		if err != nil {
			errSigChild = err
			return
		}
		sigChildDir = dir
		binPath := filepath.Join(dir, "sigchild")
		cmd := exec.CommandContext(context.Background(), "go", "build", "-trimpath", "-o", binPath, "./testdata/sigchild")
		cmd.Env = append(append([]string(nil), initialTestEnv...), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			errSigChild = fmt.Errorf("failed building sigchild helper: %w\n%s", err, string(out))
			return
		}
		sigChildPath = binPath
	})
	if errSigChild != nil {
		t.Fatal(errSigChild)
	}
	return sigChildPath
}

func TestVersionCommand(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	code := run([]string{"version"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("version exited %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "oap ") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	errOut.Reset()
	code = run([]string{"--json", "version"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("--json version exited %d: %s", code, errOut.String())
	}
	var parsed versionInfo
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json version output: %v", err)
	}
	if parsed.Version == "" || parsed.Go == "" {
		t.Fatalf("incomplete version json: %+v", parsed)
	}
}

func TestProxyRejectsChoreCapsInCraftMode(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	code := run([]string{"proxy", "--max-requests", "5"}, &out, &errOut)
	if code == 0 {
		t.Fatal("expected proxy without --chore-mode to reject --max-requests")
	}
	if !strings.Contains(errOut.String(), "craft mode") {
		t.Fatalf("unexpected error output: %q", errOut.String())
	}

	for _, args := range [][]string{
		{"proxy", "--max-spend-usd", "NaN"},
		{"proxy", "--chore-mode", "--max-spend-usd", "NaN"},
		{"proxy", "--chore-mode", "--max-spend-usd", "Inf"},
	} {
		out.Reset()
		errOut.Reset()
		if badCode := run(args, &out, &errOut); badCode == 0 {
			t.Fatalf("expected non-zero exit for %v", args)
		}
	}
}

func TestShimCLIExitCodePropagation(t *testing.T) {
	t.Parallel()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	sockDir, err := os.MkdirTemp("/tmp", "oapcli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "p.sock")

	prov, err := proxy.NewOpenAIProvider(proxy.BuiltinConfig{
		BaseURL: upstream.URL,
		APIKey:  "test-key-not-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	reg := proxy.NewRegistry()
	if err := reg.Register(prov); err != nil {
		t.Fatal(err)
	}
	srv, err := proxy.NewServer(proxy.ServerConfig{
		SocketPath: sockPath,
		Registry:   reg,
	})
	if err != nil {
		t.Fatal(err)
	}
	wait, err := srv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = srv.Shutdown(t.Context())
		_ = wait()
	}()

	var out, errOut bytes.Buffer
	code := run([]string{
		"shim",
		"--sock", sockPath,
		"--listen", "127.0.0.1:0",
		"--",
		"sh", "-c", "exit 42",
	}, &out, &errOut)
	if code != 42 {
		t.Fatalf("expected child exit code 42, got %d (stderr=%q)", code, errOut.String())
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestShimPreservesSIGINTForChild(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "oapsig-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "p.sock")

	reg := proxy.NewRegistry()
	srv, err := proxy.NewServer(proxy.ServerConfig{SocketPath: sockPath, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	wait, err := srv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = srv.Shutdown(context.Background())
		_ = wait()
	}()

	exePath := buildSigChildBinary(t)
	var out syncBuffer
	ready := make(chan struct{})
	done := make(chan int, 1)
	go func() {
		code, runErr := proxy.RunShim(context.Background(), proxy.ShimConfig{
			SocketPath: sockPath,
			ListenAddr: "127.0.0.1:0",
			Command:    []string{exePath},
			Env:        []string{"PATH=" + os.Getenv("PATH")},
			Stdout:     &out,
			OnReady:    func(string) { close(ready) },
		})
		if runErr != nil {
			t.Errorf("RunShim error: %v", runErr)
		}
		done <- code
	}()

	<-ready
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(out.String(), "READY") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = syscall.Kill(os.Getpid(), syscall.SIGINT)

	select {
	case code := <-done:
		if code != 77 || !strings.Contains(out.String(), "GOT_SIGINT") {
			t.Fatalf("expected child trap on SIGINT (code 77, GOT_SIGINT), got code=%d out=%q", code, out.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for shim child to receive SIGINT")
	}
}

func TestShimPreservesSIGUSR1ForChild(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "oapusr1-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "p.sock")

	reg := proxy.NewRegistry()
	srv, err := proxy.NewServer(proxy.ServerConfig{SocketPath: sockPath, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	wait, err := srv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = srv.Shutdown(context.Background())
		_ = wait()
	}()

	exePath := buildSigChildBinary(t)
	var out syncBuffer
	ready := make(chan struct{})
	done := make(chan int, 1)
	go func() {
		code, runErr := proxy.RunShim(context.Background(), proxy.ShimConfig{
			SocketPath: sockPath,
			ListenAddr: "127.0.0.1:0",
			Command:    []string{exePath},
			Env:        []string{"PATH=" + os.Getenv("PATH")},
			Stdout:     &out,
			OnReady:    func(string) { close(ready) },
		})
		if runErr != nil {
			t.Errorf("RunShim error: %v", runErr)
		}
		done <- code
	}()

	<-ready
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(out.String(), "READY") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = syscall.Kill(os.Getpid(), syscall.SIGUSR1)

	select {
	case code := <-done:
		if code != 79 || !strings.Contains(out.String(), "GOT_SIGUSR1") {
			t.Fatalf("expected child trap on SIGUSR1 (code 79, GOT_SIGUSR1), got code=%d out=%q", code, out.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for shim child to receive SIGUSR1")
	}
}
